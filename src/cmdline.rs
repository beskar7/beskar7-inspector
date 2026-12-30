//! Parse the `beskar7.*` kernel cmdline parameters that the controller's `/boot`
//! endpoint renders for the inspector (contract §5). The inspector reads these
//! from `/proc/cmdline`.
//!
//! Security (contract §5/§9): the cmdline carries the bearer token
//! (`beskar7.token`). It is wrapped in [`Secret`] here so downstream code cannot
//! accidentally log it, and parse errors name only parameter *keys*, never their
//! values.

use std::time::Duration;

use crate::disk_requirements::{RawDiskRequirements, RequirementsError};
use crate::net::StaticIp;
use crate::secret::Secret;
use crate::target_disk::DiskChoice;

/// What the controller booted the inspector for (`beskar7.mode`, contract v4.5 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BootMode {
    /// No `beskar7.mode`: inspect, then provision.
    #[default]
    Provision,
    /// `beskar7.mode=clean`: wipe every disk of a released host and report (§9.3).
    Clean,
    /// `beskar7.mode=inspect`: report an unclaimed host, touch no disk, power off (§9.4).
    Inspect,
}

/// How the per-host data lands on the target disk (`beskar7.layout`, contract v5 §5).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ImageLayout {
    /// No `beskar7.layout`, or `kairos`: the `COS_OEM` inject (§9.1 step 5).
    #[default]
    Kairos,
    /// `beskar7.layout=generic`: the `CIDATA` config drive (§9.5).
    Generic {
        /// `beskar7.hostname`: the owner Machine's name, written as `local-hostname`.
        hostname: String,
    },
}

/// What the inspector does after a `2xx` on `/provisioned` (`beskar7.handoff`, contract v5.2 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Handoff {
    /// No `beskar7.handoff`: `reboot(2)` into the written disk.
    #[default]
    Reboot,
    /// `beskar7.handoff=power-off`: set `BootNext` to the disk's entry and power off (§9.1 step 7).
    PowerOff,
}

/// The cmdline key that selects the handoff after `/provisioned`.
const HANDOFF_KEY: &str = "beskar7.handoff";
/// The `beskar7.handoff` value that powers the host off.
const HANDOFF_POWER_OFF: &str = "power-off";

/// The cmdline key that selects the image layout.
const LAYOUT_KEY: &str = "beskar7.layout";
/// The `beskar7.layout` value of a Kairos image, the same as no layout.
const LAYOUT_KAIROS: &str = "kairos";
/// The `beskar7.layout` value of a cloud image with a config drive.
const LAYOUT_GENERIC: &str = "generic";
/// The cmdline key carrying the hostname of a `generic` layout.
const HOSTNAME_KEY: &str = "beskar7.hostname";
/// The longest DNS label, which `beskar7.hostname` carries.
const MAX_HOSTNAME_LEN: usize = 63;

/// The cmdline key of the callback CA as a PEM file.
const CA_KEY: &str = "beskar7.ca";
/// The cmdline key of the callback CA in its shorter form (v5.5).
const CA_DER_KEY: &str = "beskar7.ca-der";

/// The cmdline key that pins the target disk.
const DISK_KEY: &str = "beskar7.disk";

/// The cmdline key that selects the boot mode.
const MODE_KEY: &str = "beskar7.mode";
/// The `beskar7.mode` value of a cleaning boot.
const MODE_CLEAN: &str = "clean";
/// The `beskar7.mode` value of an onboarding (inspect) boot.
const MODE_INSPECT: &str = "inspect";

/// The boot parameters the controller renders onto the kernel cmdline (§5).
///
/// `Debug` is derived: every field except [`token`](Self::token) is non-secret,
/// and the token field redacts itself, so debug-formatting `BootParams` cannot
/// leak the bearer token. (It is still not the full `/proc/cmdline`, which §9
/// forbids logging.)
#[derive(Debug, Clone)]
pub struct BootParams {
    /// `beskar7.api` — externally-reachable HTTPS base URL of the callback
    /// server. Scheme/`.svc` validation is the TLS client's job (§8), not the
    /// parser's.
    pub api: String,
    /// `beskar7.namespace` — PhysicalHost namespace (endpoint path segment).
    pub namespace: String,
    /// `beskar7.host` — PhysicalHost name (endpoint path segment).
    pub host: String,
    /// `beskar7.token` — per-host bearer token. Secret.
    pub token: Secret,
    /// `beskar7.target` — URL of the whole-disk OS image (a Kairos raw image)
    /// the inspector streams onto the target disk. Fetched over plain HTTP; its
    /// integrity is anchored by [`target_digest`](Self::target_digest), not TLS
    /// (contract §8.1). An `oci://` reference names a disk image in an OCI
    /// registry instead (v5.3 §8.3). Non-secret.
    pub target: String,
    /// `beskar7.target-digest` — expected SHA-256 of the bytes at
    /// [`target`](Self::target), or of the manifest of an `oci://` image, as the
    /// raw `sha256:<64-lowercase-hex>` string the controller rendered. This is
    /// the integrity/authenticity anchor for the target image (contract §8.1): the inspector refuses to mount, inject
    /// user-data, or reboot unless the written image hashes to this value. Kept
    /// as the raw string here; format parsing and the constant-length compare are
    /// the image fetcher's responsibility (§8.1), mirroring how
    /// [`ca`](Self::ca) defers decoding to the TLS client. Non-secret.
    pub target_digest: String,
    /// `beskar7.provider-id` — the per-host CAPI ProviderID, always rendered by the
    /// controller in the form `b7://<namespace>/<host>` (contract §5, v4.2). The
    /// inspector writes it verbatim to `/oem/beskar7/provider-id` on the target's
    /// `COS_OEM` partition during the same mount session as `99_beskar7.yaml`
    /// ([`crate::deploy::inject_oem_config`], §9.1 5.4), so a *shared* bootstrap
    /// template can derive a *per-host* kubelet `--provider-id` (D-014 P2). Required
    /// and non-empty, like [`target_digest`](Self::target_digest); kept as the raw
    /// string here (the deploy step writes the bytes as-is). Non-secret.
    pub provider_id: String,
    /// The CA used to verify the callback's TLS certificate, from `beskar7.ca` or
    /// `beskar7.ca-der`. Kept as the raw value; decoding and validation are the TLS
    /// client's responsibility (§8). Non-secret (a public CA cert).
    pub ca: CallbackCa,
    /// How to choose the target disk: the `beskar7.disk` pin, the v5.4 `beskar7.disk-*`
    /// requirements, or neither. Invalid requirements are kept here instead of failing the
    /// parse, since the report must still go out (section 5.1). Non-secret.
    pub disk: DiskChoice,
    /// `BOOTIF` — the provisioning NIC's MAC, in the pxelinux/iPXE
    /// `01-aa-bb-cc-dd-ee-ff` form (a `01` hardware-type prefix + the MAC of the
    /// interface that PXE-booted). Used by [`crate::net`] to pick which NIC to
    /// DHCP-configure (contract §networking). NOT a `beskar7.*` key — it is the
    /// established netboot convention. Non-secret; `None` if absent (then `net`
    /// falls back to the single physical NIC).
    pub bootif: Option<String>,
    /// `beskar7.ip` — optional static network configuration for DHCP-less /
    /// VLAN-pinned provisioning networks (D-013), in the kernel-`ip=` subset
    /// `<ip>::<gw>:<mask>[:<dns>]`. When `Some`, [`crate::net`] configures the
    /// pinned NIC statically and skips DHCP; when `None`, DHCP is used. Parsing
    /// and the static-vs-DHCP branch are `net`'s responsibility (§8.2).
    pub ip: Option<StaticIp>,
    /// `beskar7.timeout` — optional inspector-side overall timeout.
    pub timeout: Option<Duration>,
    /// `beskar7.debug`: asks for verbose console logging (§10.2); there is no debug shell.
    pub debug: bool,
    /// `beskar7.mode`; in [`BootMode::Clean`] and [`BootMode::Inspect`] the target, digest,
    /// provider-id, disk and ip are empty.
    pub mode: BootMode,
    /// `beskar7.layout` with `beskar7.hostname` (v5); always [`ImageLayout::Kairos`]
    /// outside [`BootMode::Provision`]. Non-secret.
    pub layout: ImageLayout,
    /// `beskar7.handoff` (v5.2); always [`Handoff::Reboot`] outside [`BootMode::Provision`].
    /// Non-secret.
    pub handoff: Handoff,
}

/// The callback CA, in the one form the cmdline has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallbackCa {
    /// `beskar7.ca`: base64 of a PEM file.
    Pem(String),
    /// `beskar7.ca-der` (v5.5): base64 of each certificate's DER bytes, separated by
    /// commas. The controller sends it when the cmdline is too long with a PEM file.
    Der(String),
}

/// Errors from parsing the kernel cmdline. Messages never include parameter
/// *values* (one of which is the bearer token).
#[derive(Debug, thiserror::Error)]
pub enum CmdlineError {
    /// One or more required `beskar7.*` parameters were absent or empty. Only the
    /// parameter *names* are reported.
    #[error("missing or empty required kernel cmdline parameter(s): {0}")]
    MissingRequired(String),
    /// Both `beskar7.ca` and `beskar7.ca-der` were given (§5, fail closed).
    #[error("{CA_KEY} and {CA_DER_KEY} are given together")]
    TwoCaForms,
    /// `beskar7.timeout` was present but not a non-negative integer of seconds.
    #[error("beskar7.timeout is not a valid non-negative integer number of seconds")]
    InvalidTimeout,
    /// `beskar7.ip` was present but not the `<ip>::<gw>:<mask>[:<dns>]` form. Static
    /// config is explicitly requested, so a malformed value fails rather than
    /// silently falling back to DHCP.
    #[error("beskar7.ip is not a valid static network spec (<ip>::<gw>:<mask>[:<dns>])")]
    InvalidStaticIp,
    /// `beskar7.mode` was present with a value other than `clean` or `inspect`.
    #[error("beskar7.mode is not a known mode")]
    InvalidMode,
    /// `beskar7.mode` was given more than once with different values.
    #[error("beskar7.mode is given twice with different values")]
    ConflictingMode,
    /// `beskar7.layout` was present with a value other than `kairos` or `generic`,
    /// or given twice with different values (§5, fail closed).
    #[error("beskar7.layout is not a known layout")]
    InvalidLayout,
    /// `beskar7.handoff` was present with a value other than `power-off`, or given
    /// twice with different values (§5, fail closed).
    #[error("beskar7.handoff is not a known handoff")]
    InvalidHandoff,
    /// `beskar7.layout=generic` without a valid `beskar7.hostname`, or with two
    /// different ones (§5, fail closed).
    #[error(
        "beskar7.hostname is missing, given twice with different values, or not a single DNS label"
    )]
    InvalidHostname,
    /// `/proc/cmdline` could not be read.
    #[error("reading /proc/cmdline")]
    Io(#[from] std::io::Error),
}

impl BootParams {
    /// Read and parse `/proc/cmdline`.
    pub fn from_proc_cmdline() -> Result<Self, CmdlineError> {
        let raw = std::fs::read_to_string("/proc/cmdline")?;
        Self::parse(&raw)
    }

    /// Parse boot parameters from a raw kernel cmdline string.
    ///
    /// Non-`beskar7.*` parameters are ignored. On a duplicate `beskar7.*` key the
    /// last occurrence wins, matching kernel cmdline convention, except for
    /// `beskar7.mode`, `beskar7.layout` and `beskar7.handoff` on a provisioning boot, and
    /// `beskar7.hostname` when the layout is `generic`: two different values are refused
    /// (§5, fail closed).
    pub fn parse(cmdline: &str) -> Result<Self, CmdlineError> {
        let mut api = None;
        let mut namespace = None;
        let mut host = None;
        let mut token = None;
        let mut target = None;
        let mut target_digest = None;
        let mut provider_id = None;
        let mut ca_pem = None;
        let mut ca_der = None;
        let mut pin = None;
        let mut pin_given = false;
        let mut disk_requirements = RawDiskRequirements::default();
        let mut bootif = None;
        let mut ip = None;
        let mut timeout = None;
        let mut debug = false;
        let mut mode = None;
        let mut layout = SingleValue::default();
        let mut hostname = SingleValue::default();
        let mut handoff = SingleValue::default();

        for param in cmdline.split_ascii_whitespace() {
            // Split on the FIRST '=' so that base64 '=' padding in beskar7.ca is
            // preserved in the value.
            let Some((key, value)) = param.split_once('=') else {
                // A bare `beskar7.mode` is a mode we don't know, not a provisioning run.
                if param == MODE_KEY {
                    set_mode(&mut mode, "")?;
                }
                if param == LAYOUT_KEY {
                    layout.set("");
                }
                if param == HANDOFF_KEY {
                    handoff.set("");
                }
                if param == DISK_KEY {
                    pin_given = true;
                }
                if let Some(slot) = disk_requirements.slot(param) {
                    slot.set("");
                }
                continue;
            };
            match key {
                "beskar7.api" => api = non_empty(value),
                "beskar7.namespace" => namespace = non_empty(value),
                "beskar7.host" => host = non_empty(value),
                "beskar7.token" => token = non_empty(value),
                "beskar7.target" => target = non_empty(value),
                "beskar7.target-digest" => target_digest = non_empty(value),
                "beskar7.provider-id" => provider_id = non_empty(value),
                CA_KEY => ca_pem = non_empty(value),
                CA_DER_KEY => ca_der = non_empty(value),
                DISK_KEY => {
                    pin_given = true;
                    pin = non_empty(value);
                }
                // The pxelinux/iPXE netboot convention (not a beskar7.* key).
                "BOOTIF" => bootif = non_empty(value),
                "beskar7.ip" => ip = non_empty(value),
                "beskar7.timeout" => {
                    if !value.is_empty() {
                        let secs: u64 = value.parse().map_err(|_| CmdlineError::InvalidTimeout)?;
                        timeout = Some(Duration::from_secs(secs));
                    }
                }
                "beskar7.debug" => debug = value.eq_ignore_ascii_case("true"),
                MODE_KEY => set_mode(&mut mode, value)?,
                LAYOUT_KEY => layout.set(value),
                HOSTNAME_KEY => hostname.set(value),
                HANDOFF_KEY => handoff.set(value),
                _ => {
                    if let Some(slot) = disk_requirements.slot(key) {
                        slot.set(value);
                    }
                }
            }
        }

        let mode = match mode {
            None => BootMode::Provision,
            Some(MODE_CLEAN) => BootMode::Clean,
            Some(MODE_INSPECT) => BootMode::Inspect,
            Some(_) => return Err(CmdlineError::InvalidMode),
        };

        // A cleaning or inspect boot carries none of a claim's parameters, and ignores any it is given (§5).
        if mode != BootMode::Provision {
            target = Some(String::new());
            target_digest = Some(String::new());
            provider_id = Some(String::new());
            pin = None;
            pin_given = false;
            disk_requirements = RawDiskRequirements::default();
            ip = None;
            layout = SingleValue::default();
            handoff = SingleValue::default();
        }
        if layout.conflict {
            return Err(CmdlineError::InvalidLayout);
        }
        let layout = parse_layout(layout.value, hostname)?;
        let handoff = parse_handoff(handoff)?;
        let disk = match disk_requirements.parse() {
            Ok(None) => pin.map_or(DiskChoice::Smallest, DiskChoice::Pinned),
            Ok(Some(_)) if pin_given => DiskChoice::Invalid(RequirementsError::WithPin),
            Ok(Some(requirements)) => DiskChoice::Matching(requirements),
            Err(e) => DiskChoice::Invalid(e),
        };
        let ip = ip
            .map(|v| StaticIp::parse(&v).ok_or(CmdlineError::InvalidStaticIp))
            .transpose()?;
        let ca = match (ca_pem, ca_der) {
            (Some(_), Some(_)) => return Err(CmdlineError::TwoCaForms),
            (Some(pem), None) => Some(CallbackCa::Pem(pem)),
            (None, der) => der.map(CallbackCa::Der),
        };

        let mut missing = Vec::new();
        for (name, present) in [
            ("beskar7.api", api.is_some()),
            ("beskar7.namespace", namespace.is_some()),
            ("beskar7.host", host.is_some()),
            ("beskar7.token", token.is_some()),
            ("beskar7.target", target.is_some()),
            ("beskar7.target-digest", target_digest.is_some()),
            ("beskar7.provider-id", provider_id.is_some()),
            (CA_KEY, ca.is_some()),
        ] {
            if !present {
                missing.push(name);
            }
        }
        if !missing.is_empty() {
            return Err(CmdlineError::MissingRequired(missing.join(", ")));
        }

        Ok(BootParams {
            // Each `expect` is guarded by the missing-required check above.
            api: api.expect("api present"),
            namespace: namespace.expect("namespace present"),
            host: host.expect("host present"),
            token: Secret::new(token.expect("token present")),
            target: target.expect("target present"),
            target_digest: target_digest.expect("target_digest present"),
            provider_id: provider_id.expect("provider_id present"),
            ca: ca.expect("ca present"),
            disk,
            bootif,
            ip,
            timeout,
            debug,
            mode,
            layout,
            handoff,
        })
    }
}

/// The values seen for a cmdline key that must not take two different ones. A
/// conflict is refused only where the key is used, since a boot ignores the
/// parameters it does not need (§5).
#[derive(Debug, Default)]
pub(crate) struct SingleValue<'a> {
    pub(crate) value: Option<&'a str>,
    pub(crate) conflict: bool,
}

impl<'a> SingleValue<'a> {
    /// Record `value`, noting a conflict when it differs from an earlier one.
    pub(crate) fn set(&mut self, value: &'a str) {
        match self.value {
            Some(earlier) if earlier != value => self.conflict = true,
            _ => self.value = Some(value),
        }
    }
}

/// The [`ImageLayout`] for a `beskar7.layout` value and the `beskar7.hostname` it needs.
fn parse_layout(
    layout: Option<&str>,
    hostname: SingleValue<'_>,
) -> Result<ImageLayout, CmdlineError> {
    match layout {
        None | Some(LAYOUT_KAIROS) => Ok(ImageLayout::Kairos),
        Some(LAYOUT_GENERIC) => match hostname.value {
            Some(h) if !hostname.conflict && valid_hostname(h) => Ok(ImageLayout::Generic {
                hostname: h.to_string(),
            }),
            _ => Err(CmdlineError::InvalidHostname),
        },
        Some(_) => Err(CmdlineError::InvalidLayout),
    }
}

/// The [`Handoff`] for the `beskar7.handoff` values seen; anything but one `power-off` is refused.
fn parse_handoff(handoff: SingleValue<'_>) -> Result<Handoff, CmdlineError> {
    // Needed only because an older controller never powers the host back on: drop it in the next major contract.
    if handoff.conflict {
        return Err(CmdlineError::InvalidHandoff);
    }
    match handoff.value {
        None => Ok(Handoff::Reboot),
        Some(HANDOFF_POWER_OFF) => Ok(Handoff::PowerOff),
        Some(_) => Err(CmdlineError::InvalidHandoff),
    }
}

/// Whether `h` is a single DNS label: `[a-z0-9-]`, alphanumeric at both ends, no dots.
fn valid_hostname(h: &str) -> bool {
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let bytes = h.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_HOSTNAME_LEN
        && alnum(bytes[0])
        && alnum(bytes[bytes.len() - 1])
        && bytes.iter().all(|&c| alnum(c) || c == b'-')
}

/// Record a `beskar7.mode` value, refusing one that differs from an earlier one.
fn set_mode<'a>(mode: &mut Option<&'a str>, value: &'a str) -> Result<(), CmdlineError> {
    match *mode {
        Some(earlier) if earlier != value => Err(CmdlineError::ConflictingMode),
        _ => {
            *mode = Some(value);
            Ok(())
        }
    }
}

/// `Some(value)` if non-empty, else `None`, so an empty required parameter is
/// treated as missing.
fn non_empty(value: &str) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_requirements::DiskRequirements;

    // A valid digest literal (the SHA-256 of the empty input) reused across the
    // success-path fixtures; the parser stores it verbatim, so any well-formed
    // value works here.
    const DIGEST: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    // A realistic cmdline: the beskar7.* params interleaved with ordinary kernel
    // arguments the parser must ignore.
    const FULL: &str = "BOOT_IMAGE=/vmlinuz \
        beskar7.api=https://beskar7.example.com:8082 \
        beskar7.namespace=tenant-a \
        beskar7.host=node-01 \
        beskar7.token=Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OWFiY2RlZmdoaWprbA \
        beskar7.target=https://images.example.com/kairos-v3-amd64.raw \
        beskar7.target-digest=sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 \
        beskar7.provider-id=b7://tenant-a/node-01 \
        beskar7.ca=LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg== \
        beskar7.timeout=600 beskar7.debug=true console=ttyS0,115200n8 quiet";

    fn minimal() -> String {
        format!(
            "beskar7.api=https://h:8082 beskar7.namespace=ns beskar7.host=h \
             beskar7.token=tok beskar7.target=https://t beskar7.target-digest={DIGEST} \
             beskar7.provider-id=b7://ns/h beskar7.ca=Zm9v"
        )
    }

    #[test]
    fn parses_full_cmdline() {
        let p = BootParams::parse(FULL).expect("valid cmdline");
        assert_eq!(p.api, "https://beskar7.example.com:8082");
        assert_eq!(p.namespace, "tenant-a");
        assert_eq!(p.host, "node-01");
        assert_eq!(
            p.token.expose(),
            "Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OWFiY2RlZmdoaWprbA"
        );
        assert_eq!(p.target, "https://images.example.com/kairos-v3-amd64.raw");
        assert_eq!(p.target_digest, DIGEST);
        assert_eq!(p.provider_id, "b7://tenant-a/node-01");
        assert_eq!(
            p.ca,
            CallbackCa::Pem("LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg==".into())
        );
        assert_eq!(p.timeout, Some(Duration::from_secs(600)));
        assert!(p.debug);
    }

    /// The cmdline beskar7 renders for a cleaning boot (contract v4.4 §4.1).
    const CLEAN: &str = "beskar7.api=https://h:8082 beskar7.namespace=ns beskar7.host=h \
        beskar7.token=tok beskar7.mode=clean beskar7.ca=Zm9v BOOTIF=01-52-54-00-12-34-56";

    #[test]
    fn clean_mode_needs_no_target_digest_or_provider_id() {
        let p = BootParams::parse(CLEAN).expect("valid clean cmdline");
        assert_eq!(p.mode, BootMode::Clean);
        assert_eq!(p.host, "h");
        assert_eq!(p.token.expose(), "tok");
        assert!(p.target.is_empty());
        assert!(p.target_digest.is_empty());
        assert!(p.provider_id.is_empty());
        assert_eq!(p.bootif.as_deref(), Some("01-52-54-00-12-34-56"));
    }

    #[test]
    fn clean_mode_ignores_a_claims_parameters() {
        let line = format!(
            "{CLEAN} beskar7.target=https://t beskar7.target-digest={DIGEST} \
             beskar7.provider-id=b7://ns/h beskar7.disk=sda beskar7.ip=10.0.0.2::10.0.0.1:24"
        );
        let p = BootParams::parse(&line).expect("valid");
        assert!(p.target.is_empty());
        assert!(p.target_digest.is_empty());
        assert!(p.provider_id.is_empty());
        assert_eq!(p.disk, DiskChoice::Smallest);
        assert_eq!(p.ip, None);
    }

    #[test]
    fn inspect_mode_ignores_a_claims_parameters() {
        let line = format!(
            "{} beskar7.target=https://t beskar7.target-digest={DIGEST} \
             beskar7.provider-id=b7://ns/h beskar7.disk=sda beskar7.ip=not-an-ip",
            CLEAN.replace("beskar7.mode=clean", "beskar7.mode=inspect")
        );
        let p = BootParams::parse(&line).expect("valid");
        assert_eq!(p.mode, BootMode::Inspect);
        assert!(p.target.is_empty());
        assert!(p.target_digest.is_empty());
        assert!(p.provider_id.is_empty());
        assert_eq!(p.disk, DiskChoice::Smallest);
        assert_eq!(p.ip, None);
    }

    #[test]
    fn inspect_mode_still_requires_the_callback_parameters() {
        match BootParams::parse("beskar7.mode=inspect beskar7.api=https://h").unwrap_err() {
            CmdlineError::MissingRequired(names) => {
                assert!(names.contains("beskar7.token"), "names: {names}");
                assert!(!names.contains("beskar7.target"), "names: {names}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn clean_mode_still_requires_the_callback_parameters() {
        match BootParams::parse("beskar7.mode=clean beskar7.api=https://h").unwrap_err() {
            CmdlineError::MissingRequired(names) => {
                assert!(names.contains("beskar7.token"), "names: {names}");
                assert!(!names.contains("beskar7.target"), "names: {names}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn unknown_mode_is_refused() {
        let line = format!("{} beskar7.mode=erase", minimal());
        assert!(matches!(
            BootParams::parse(&line),
            Err(CmdlineError::InvalidMode)
        ));
    }

    #[test]
    fn clean_mode_ignores_an_invalid_ip() {
        let line = format!("{CLEAN} beskar7.ip=not-an-ip");
        let p = BootParams::parse(&line).expect("valid");
        assert_eq!(p.ip, None);
    }

    #[test]
    fn a_bare_mode_is_refused() {
        let line = format!("{} beskar7.mode", minimal());
        assert!(matches!(
            BootParams::parse(&line),
            Err(CmdlineError::InvalidMode)
        ));
    }

    #[test]
    fn two_different_modes_are_refused() {
        for modes in [
            "beskar7.mode=inspect beskar7.mode=clean",
            "beskar7.mode=clean beskar7.mode=inspect",
            "beskar7.mode=erase beskar7.mode=clean",
            "beskar7.mode beskar7.mode=inspect",
        ] {
            let line = format!("{} {modes}", minimal());
            assert!(
                matches!(BootParams::parse(&line), Err(CmdlineError::ConflictingMode)),
                "{modes}"
            );
        }
    }

    #[test]
    fn the_same_mode_twice_is_fine() {
        let line = format!("{} beskar7.mode=inspect beskar7.mode=inspect", minimal());
        assert_eq!(
            BootParams::parse(&line).expect("valid").mode,
            BootMode::Inspect
        );
    }

    #[test]
    fn no_mode_is_a_provisioning_run() {
        assert_eq!(
            BootParams::parse(&minimal()).expect("valid").mode,
            BootMode::Provision
        );
    }

    #[test]
    fn minimal_required_only_has_no_timeout_and_no_debug() {
        let p = BootParams::parse(&minimal()).expect("valid");
        assert_eq!(p.timeout, None);
        assert!(!p.debug);
    }

    #[test]
    fn optional_disk_is_the_smallest_when_absent_and_pinned_when_set() {
        // Absent in the minimal cmdline.
        let p = BootParams::parse(&minimal()).expect("valid");
        assert_eq!(p.disk, DiskChoice::Smallest);

        // Present (a by-id path) is captured verbatim; resolution is target_disk's job.
        let pinned = format!("{} beskar7.disk=/dev/disk/by-id/nvme-FOO", minimal());
        let p = BootParams::parse(&pinned).expect("valid");
        assert_eq!(
            p.disk,
            DiskChoice::Pinned("/dev/disk/by-id/nvme-FOO".into())
        );
    }

    #[test]
    fn optional_ip_is_none_when_absent_and_parsed_when_set() {
        // Absent -> DHCP path.
        let p = BootParams::parse(&minimal()).expect("valid");
        assert_eq!(p.ip, None);

        // Present -> parsed into a StaticIp (full parse is covered in net::tests).
        let line = format!(
            "{} beskar7.ip=192.168.150.10::192.168.150.1:255.255.255.0",
            minimal()
        );
        let p = BootParams::parse(&line).expect("valid");
        let ip = p.ip.expect("static ip parsed");
        assert_eq!(ip.ip, std::net::Ipv4Addr::new(192, 168, 150, 10));
        assert_eq!(ip.gateway, Some(std::net::Ipv4Addr::new(192, 168, 150, 1)));
        assert_eq!(ip.prefix_len, 24);
    }

    #[test]
    fn malformed_ip_is_a_named_error_not_a_silent_dhcp_fallback() {
        let line = format!("{} beskar7.ip=garbage", minimal());
        assert!(matches!(
            BootParams::parse(&line),
            Err(CmdlineError::InvalidStaticIp)
        ));
    }

    #[test]
    fn the_shorter_ca_takes_the_place_of_the_pem_in_every_mode() {
        for mode in ["", "beskar7.mode=clean", "beskar7.mode=inspect"] {
            let line = format!("{} {mode}", minimal())
                .replace("beskar7.ca=Zm9v", "beskar7.ca-der=Zm9v,YmE=");
            let p = BootParams::parse(&line).expect("valid");
            assert_eq!(p.ca, CallbackCa::Der("Zm9v,YmE=".into()), "{mode}");
        }
    }

    #[test]
    fn both_ca_forms_together_are_refused() {
        for mode in ["", "beskar7.mode=clean", "beskar7.mode=inspect"] {
            let line = format!("{} beskar7.ca-der=Zm9v {mode}", minimal());
            assert!(
                matches!(BootParams::parse(&line), Err(CmdlineError::TwoCaForms)),
                "{mode}"
            );
        }
    }

    #[test]
    fn a_boot_without_either_ca_form_names_beskar7_ca() {
        for ca in ["", "beskar7.ca-der=", "beskar7.ca-der", "beskar7.ca="] {
            let line = minimal().replace("beskar7.ca=Zm9v", ca);
            match BootParams::parse(&line).unwrap_err() {
                CmdlineError::MissingRequired(names) => assert_eq!(names, "beskar7.ca", "{ca}"),
                e => panic!("{ca}: {e:?}"),
            }
        }
    }

    #[test]
    fn empty_disk_value_is_treated_as_absent() {
        let line = format!("{} beskar7.disk=", minimal());
        let p = BootParams::parse(&line).expect("valid");
        assert_eq!(p.disk, DiskChoice::Smallest);
    }

    /// The disk choice of a provisioning boot with `extra` parameters.
    fn disk_choice(extra: &str) -> DiskChoice {
        BootParams::parse(&format!("{} {extra}", minimal()))
            .expect("the parse goes on")
            .disk
    }

    #[test]
    fn disk_requirements_are_parsed() {
        let all = "beskar7.disk-min-gb=400 beskar7.disk-max-gb=2000 \
                   beskar7.disk-type=NVMe beskar7.disk-model=ACME%20SSD*";
        let want = DiskRequirements {
            min_size_gb: Some(400),
            max_size_gb: Some(2000),
            disk_type: Some("NVMe"),
            model: Some("ACME SSD*".into()),
        };
        assert_eq!(disk_choice(all), DiskChoice::Matching(want));

        let twice = "beskar7.disk-type=SSD beskar7.disk-type=SSD";
        let want = DiskRequirements {
            disk_type: Some("SSD"),
            ..DiskRequirements::default()
        };
        assert_eq!(disk_choice(twice), DiskChoice::Matching(want));
    }

    #[test]
    fn invalid_disk_requirements_do_not_fail_the_parse() {
        for (extra, want) in [
            (
                "beskar7.disk-min-gb=0",
                RequirementsError::Size("beskar7.disk-min-gb"),
            ),
            (
                "beskar7.disk-min-gb=400 beskar7.disk-type=nvme",
                RequirementsError::Type,
            ),
            ("beskar7.disk-model=", RequirementsError::Model),
        ] {
            assert_eq!(disk_choice(extra), DiskChoice::Invalid(want), "{extra}");
        }
    }

    #[test]
    fn a_bare_disk_requirement_is_invalid() {
        assert_eq!(
            disk_choice("beskar7.disk-model"),
            DiskChoice::Invalid(RequirementsError::Model)
        );
    }

    #[test]
    fn conflicting_disk_requirements_are_invalid() {
        assert_eq!(
            disk_choice("beskar7.disk-max-gb=400 beskar7.disk-max-gb=0400"),
            DiskChoice::Invalid(RequirementsError::Conflict("beskar7.disk-max-gb"))
        );
    }

    #[test]
    fn disk_requirements_with_a_pin_are_invalid() {
        for pin in ["beskar7.disk=sda", "beskar7.disk=", "beskar7.disk"] {
            assert_eq!(
                disk_choice(&format!("{pin} beskar7.disk-type=SSD")),
                DiskChoice::Invalid(RequirementsError::WithPin),
                "{pin}"
            );
        }
    }

    #[test]
    fn an_unknown_disk_key_is_ignored() {
        assert_eq!(disk_choice("beskar7.disk-foo=1"), DiskChoice::Smallest);
    }

    #[test]
    fn clean_and_inspect_boots_ignore_disk_requirements() {
        for mode in ["clean", "inspect"] {
            for extra in [
                "beskar7.disk-type=SSD",
                "beskar7.disk-type=nvme",
                "beskar7.disk=sda beskar7.disk-type=SSD",
            ] {
                assert_eq!(
                    disk_choice(&format!("{extra} beskar7.mode={mode}")),
                    DiskChoice::Smallest,
                    "{mode}: {extra}"
                );
            }
        }
    }

    #[test]
    fn bootif_is_parsed_from_the_pxelinux_convention() {
        let p = BootParams::parse(&minimal()).expect("valid");
        assert_eq!(p.bootif, None);
        let line = format!("{} BOOTIF=01-52-54-00-12-34-56", minimal());
        let p = BootParams::parse(&line).expect("valid");
        assert_eq!(p.bootif.as_deref(), Some("01-52-54-00-12-34-56"));
    }

    #[test]
    fn base64_ca_padding_is_preserved() {
        // Padding '=' must survive split_once on the first '='.
        let line = format!(
            "beskar7.api=https://h beskar7.namespace=n beskar7.host=h \
            beskar7.token=t beskar7.target=https://t beskar7.target-digest={DIGEST} \
            beskar7.provider-id=b7://n/h beskar7.ca=YWJjZGVmZ2hpamts=="
        );
        let p = BootParams::parse(&line).expect("valid");
        assert_eq!(p.ca, CallbackCa::Pem("YWJjZGVmZ2hpamts==".into()));
    }

    #[test]
    fn missing_one_required_is_named() {
        // Everything present except the token.
        let line = format!(
            "beskar7.api=https://h beskar7.namespace=n beskar7.host=h \
            beskar7.target=https://t beskar7.target-digest={DIGEST} \
            beskar7.provider-id=b7://n/h beskar7.ca=Zm9v"
        );
        match BootParams::parse(&line).unwrap_err() {
            CmdlineError::MissingRequired(names) => {
                assert!(names.contains("beskar7.token"), "names: {names}");
                assert!(!names.contains("beskar7.api"));
                assert!(!names.contains("beskar7.target-digest"), "names: {names}");
                assert!(!names.contains("beskar7.provider-id"), "names: {names}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn missing_target_digest_is_named() {
        // The v2 param: present-but-required check fires when it is absent.
        let line = "beskar7.api=https://h beskar7.namespace=n beskar7.host=h \
            beskar7.token=t beskar7.target=https://t beskar7.provider-id=b7://n/h \
            beskar7.ca=Zm9v"; // no target-digest
        match BootParams::parse(line).unwrap_err() {
            CmdlineError::MissingRequired(names) => {
                assert!(names.contains("beskar7.target-digest"), "names: {names}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn missing_provider_id_is_named() {
        // The v4.2 param: the present-but-required check fires when it is absent, so
        // a v4.1 controller's cmdline (no provider-id) is rejected by a v4.2 inspector.
        let line = format!(
            "beskar7.api=https://h beskar7.namespace=n beskar7.host=h \
            beskar7.token=t beskar7.target=https://t beskar7.target-digest={DIGEST} \
            beskar7.ca=Zm9v" // no provider-id
        );
        match BootParams::parse(&line).unwrap_err() {
            CmdlineError::MissingRequired(names) => {
                assert!(names.contains("beskar7.provider-id"), "names: {names}");
                assert!(!names.contains("beskar7.target-digest"), "names: {names}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn missing_several_required_are_all_named() {
        let err = BootParams::parse("beskar7.debug=true").unwrap_err();
        let msg = err.to_string();
        for key in [
            "beskar7.api",
            "beskar7.namespace",
            "beskar7.host",
            "beskar7.token",
            "beskar7.target",
            "beskar7.target-digest",
            "beskar7.provider-id",
            "beskar7.ca",
        ] {
            assert!(msg.contains(key), "{key} not reported in {msg:?}");
        }
    }

    #[test]
    fn empty_required_value_is_treated_as_missing() {
        let line = format!(
            "beskar7.api=https://h beskar7.namespace=n beskar7.host=h \
            beskar7.token= beskar7.target=https://t beskar7.target-digest={DIGEST} \
            beskar7.provider-id=b7://n/h beskar7.ca=Zm9v"
        ); // empty token
        let err = BootParams::parse(&line).unwrap_err();
        assert!(matches!(
            err,
            CmdlineError::MissingRequired(ref s) if s.contains("beskar7.token")
        ));
    }

    #[test]
    fn invalid_timeout_is_rejected() {
        let line = format!(
            "beskar7.api=https://h beskar7.namespace=n beskar7.host=h \
            beskar7.token=t beskar7.target=https://t beskar7.target-digest={DIGEST} \
            beskar7.provider-id=b7://n/h beskar7.ca=Zm9v beskar7.timeout=soon"
        );
        assert!(matches!(
            BootParams::parse(&line),
            Err(CmdlineError::InvalidTimeout)
        ));
    }

    #[test]
    fn duplicate_key_last_wins() {
        let line = format!(
            "beskar7.api=https://first beskar7.api=https://second \
            beskar7.namespace=n beskar7.host=h beskar7.token=t \
            beskar7.target=https://t beskar7.target-digest={DIGEST} \
            beskar7.provider-id=b7://n/h beskar7.ca=Zm9v"
        );
        let p = BootParams::parse(&line).expect("valid");
        assert_eq!(p.api, "https://second");
    }

    #[test]
    fn non_beskar7_params_are_ignored() {
        let line = format!(
            "root=/dev/sda1 ro beskar7.api=https://h beskar7.namespace=n \
            beskar7.host=h beskar7.token=t beskar7.target=https://t \
            beskar7.target-digest={DIGEST} beskar7.provider-id=b7://n/h \
            beskar7.ca=Zm9v quiet splash"
        );
        assert!(BootParams::parse(&line).is_ok());
    }

    #[test]
    fn debug_output_redacts_the_token() {
        let p = BootParams::parse(FULL).expect("valid");
        let rendered = format!("{p:?}");
        assert!(
            !rendered.contains("Zm9vYmFyYmF6"),
            "token leaked: {rendered}"
        );
        assert!(rendered.contains("redacted"));
    }

    #[test]
    fn debug_flag_is_false_unless_exactly_true() {
        let line = format!(
            "beskar7.api=https://h beskar7.namespace=n beskar7.host=h \
            beskar7.token=t beskar7.target=https://t beskar7.target-digest={DIGEST} \
            beskar7.provider-id=b7://n/h beskar7.ca=Zm9v beskar7.debug=yes"
        );
        let p = BootParams::parse(&line).expect("valid");
        assert!(!p.debug);
    }

    #[test]
    fn no_layout_is_kairos() {
        let p = BootParams::parse(&minimal()).expect("valid cmdline");
        assert_eq!(p.layout, ImageLayout::Kairos);
    }

    #[test]
    fn kairos_layout_is_the_same_as_none() {
        let p = BootParams::parse(&format!("{} beskar7.layout=kairos", minimal())).unwrap();
        assert_eq!(p.layout, ImageLayout::Kairos);
    }

    #[test]
    fn generic_layout_carries_the_hostname() {
        let p = BootParams::parse(&format!(
            "{} beskar7.layout=generic beskar7.hostname=machine-01",
            minimal()
        ))
        .unwrap();
        assert_eq!(
            p.layout,
            ImageLayout::Generic {
                hostname: "machine-01".into()
            }
        );
    }

    #[test]
    fn generic_layout_without_a_valid_hostname_fails_closed() {
        for extra in [
            "beskar7.layout=generic",
            "beskar7.layout=generic beskar7.hostname=",
            "beskar7.layout=generic beskar7.hostname=Machine-01",
            "beskar7.layout=generic beskar7.hostname=-machine",
            "beskar7.layout=generic beskar7.hostname=machine_01",
            "beskar7.layout=generic beskar7.hostname=machine.01",
        ] {
            let err = BootParams::parse(&format!("{} {extra}", minimal())).unwrap_err();
            assert!(
                matches!(err, CmdlineError::InvalidHostname),
                "{extra}: {err:?}"
            );
        }
        let long = "a".repeat(MAX_HOSTNAME_LEN + 1);
        let err = BootParams::parse(&format!(
            "{} beskar7.layout=generic beskar7.hostname={long}",
            minimal()
        ))
        .unwrap_err();
        assert!(matches!(err, CmdlineError::InvalidHostname));
    }

    #[test]
    fn generic_layout_accepts_a_hostname_of_the_longest_dns_label() {
        let longest = "a".repeat(MAX_HOSTNAME_LEN);
        assert_eq!(longest.len(), 63);
        let p = BootParams::parse(&format!(
            "{} beskar7.layout=generic beskar7.hostname={longest}",
            minimal()
        ))
        .unwrap();
        assert_eq!(p.layout, ImageLayout::Generic { hostname: longest });
    }

    #[test]
    fn unknown_or_conflicting_layout_fails_closed() {
        for extra in [
            "beskar7.layout=ignition",
            "beskar7.layout",
            "beskar7.layout=generic beskar7.layout=kairos beskar7.hostname=m",
        ] {
            let err = BootParams::parse(&format!("{} {extra}", minimal())).unwrap_err();
            assert!(
                matches!(err, CmdlineError::InvalidLayout),
                "{extra}: {err:?}"
            );
        }
    }

    #[test]
    fn two_different_hostnames_fail_a_generic_boot_only() {
        let twice = "beskar7.hostname=machine-01 beskar7.hostname=machine-02";
        let err = BootParams::parse(&format!("{} beskar7.layout=generic {twice}", minimal()))
            .unwrap_err();
        assert!(matches!(err, CmdlineError::InvalidHostname), "{err:?}");

        let kairos = BootParams::parse(&format!("{} {twice}", minimal())).unwrap();
        assert_eq!(kairos.layout, ImageLayout::Kairos);
        let clean = BootParams::parse(&format!("{CLEAN} beskar7.layout=generic {twice}")).unwrap();
        assert_eq!(clean.layout, ImageLayout::Kairos);
    }

    #[test]
    fn the_same_hostname_twice_is_accepted() {
        let p = BootParams::parse(&format!(
            "{} beskar7.layout=generic beskar7.hostname=machine-01 beskar7.hostname=machine-01",
            minimal()
        ))
        .unwrap();
        assert_eq!(
            p.layout,
            ImageLayout::Generic {
                hostname: "machine-01".into()
            }
        );
    }

    #[test]
    fn a_hostname_without_the_generic_layout_is_ignored() {
        let p = BootParams::parse(&format!("{} beskar7.hostname=machine-01", minimal())).unwrap();
        assert_eq!(p.layout, ImageLayout::Kairos);
    }

    #[test]
    fn clean_and_inspect_boots_ignore_a_conflicting_layout() {
        for boot in [
            CLEAN.to_string(),
            format!("{} beskar7.mode=inspect", minimal()),
        ] {
            let p = BootParams::parse(&format!(
                "{boot} beskar7.layout=generic beskar7.layout=kairos beskar7.hostname=m"
            ))
            .unwrap_or_else(|e| panic!("{boot}: {e:?}"));
            assert_eq!(p.layout, ImageLayout::Kairos);
        }
    }

    #[test]
    fn a_conflicting_layout_before_the_mode_still_fails_a_provisioning_boot() {
        let err = BootParams::parse(&format!(
            "beskar7.layout=generic beskar7.layout=kairos {}",
            minimal()
        ))
        .unwrap_err();
        assert!(matches!(err, CmdlineError::InvalidLayout), "{err:?}");
    }

    #[test]
    fn clean_and_inspect_boots_ignore_the_layout() {
        let p = BootParams::parse(&format!(
            "{CLEAN} beskar7.layout=generic beskar7.hostname=machine-01"
        ))
        .unwrap();
        assert_eq!(p.layout, ImageLayout::Kairos);
    }

    #[test]
    fn no_handoff_reboots() {
        let p = BootParams::parse(&minimal()).unwrap();
        assert_eq!(p.handoff, Handoff::Reboot);
    }

    #[test]
    fn power_off_handoff_is_parsed() {
        for extra in [
            "beskar7.handoff=power-off",
            "beskar7.handoff=power-off beskar7.handoff=power-off",
        ] {
            let p = BootParams::parse(&format!("{} {extra}", minimal())).unwrap();
            assert_eq!(p.handoff, Handoff::PowerOff, "{extra}");
        }
    }

    #[test]
    fn unknown_or_conflicting_handoff_fails_closed() {
        for extra in [
            "beskar7.handoff=reboot",
            "beskar7.handoff=Power-Off",
            "beskar7.handoff=",
            "beskar7.handoff",
            "beskar7.handoff=power-off beskar7.handoff=kexec",
        ] {
            let err = BootParams::parse(&format!("{} {extra}", minimal())).unwrap_err();
            assert!(
                matches!(err, CmdlineError::InvalidHandoff),
                "{extra}: {err:?}"
            );
        }
    }

    #[test]
    fn clean_and_inspect_boots_ignore_the_handoff() {
        for boot in [
            CLEAN.to_string(),
            format!("{} beskar7.mode=inspect", minimal()),
        ] {
            for extra in ["beskar7.handoff=power-off", "beskar7.handoff=bogus"] {
                let p = BootParams::parse(&format!("{boot} {extra}"))
                    .unwrap_or_else(|e| panic!("{boot} {extra}: {e:?}"));
                assert_eq!(p.handoff, Handoff::Reboot);
            }
        }
    }
}
